//! Zeroizing secret wrappers, key newtypes (`KeyEncryptionKey`, `DataEncryptionKey`,
//! `RecoverySecretKey`), checksummed human recovery string encoding, and non-secret [`MaskedHint`].

use std::borrow::Cow;
use std::fmt;

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::id::ContentDigest;

/// Byte length of all symmetric cryptographic keys (`256` bits).
pub const KEY_LEN: usize = 32;

/// Prefix for formatted 256-bit recovery keys (`BAYT-XXXX-...`).
pub const RECOVERY_KEY_PREFIX: &str = "BAYT";

/// Domain separation tag for the 24-bit SHA-256 recovery key integrity checksum.
pub const RECOVERY_KEY_CHECKSUM_TAG: &str = "bayt-vault-recovery-key-checksum-v1";

/// Length in bytes of the recovery key checksum appended before `Base32` encoding.
pub const RECOVERY_KEY_CHECKSUM_LEN: usize = 3;

const RECOVERY_PAYLOAD_LEN: usize = KEY_LEN + RECOVERY_KEY_CHECKSUM_LEN;
const RECOVERY_BASE32_GROUPS: usize = 14;
const RECOVERY_GROUP_LEN: usize = 4;

/// Variable-length secret payload wiped on drop, compared in constant time, and redacted in
/// [`fmt::Debug`].
///
/// Intentionally omits `Display`, `Serialize`, `Deserialize`, `Clone`, and `Copy` to make
/// accidental logging or serialization of raw secrets a compile-time error.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps an owned secret byte vector.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copies `bytes` into an owned [`SecretBytes`].
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Wraps a UTF-8 secret string by moving its backing byte buffer without re-allocating.
    #[must_use]
    pub fn from_utf8(secret: impl Into<String>) -> Self {
        Self(secret.into().into_bytes())
    }

    /// Borrows the raw secret bytes for cryptographic sealing or authorized credential injection.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// Returns the secret length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the secret is empty (`0` bytes).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Builds a non-secret [`MaskedHint`] safe for UI display and audit logs.
    #[must_use]
    pub fn masked_hint(&self) -> MaskedHint {
        MaskedHint::from_secret(self)
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl ConstantTimeEq for SecretBytes {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted:{} bytes>", self.0.len())
    }
}

macro_rules! define_secret_key_256 {
    ($(#[$meta:meta])* $name:ident, $label:literal) => {
        $(#[$meta])*
        pub struct $name([u8; KEY_LEN]);

        impl $name {
            /// Wraps a 32-byte key array.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
                Self(bytes)
            }

            /// Wraps a 32-byte key slice.
            ///
            /// # Errors
            ///
            /// Returns [`CryptoError::InvalidKeyLength`] if `bytes.len() != 32`.
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
                let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| {
                    CryptoError::InvalidKeyLength {
                        expected: KEY_LEN,
                        found: bytes.len(),
                    }
                })?;
                Ok(Self(arr))
            }

            /// Borrows the raw 32-byte key array.
            #[must_use]
            pub const fn expose_bytes(&self) -> &[u8; KEY_LEN] {
                &self.0
            }
        }

        impl Zeroize for $name {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.zeroize();
            }
        }

        impl ZeroizeOnDrop for $name {}

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.ct_eq(&other.0)
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq(other).into()
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(<redacted:{} bytes>)", $label, KEY_LEN)
            }
        }
    };
}

define_secret_key_256!(
    /// 256-bit Key Encryption Key (KEK) derived from passphrase + recovery key or unwrapped from
    /// a [`DeviceKeyEnvelope`](crate::device::DeviceKeyEnvelope).
    ///
    /// Zeroized on drop; `Debug` always prints `<redacted:32 bytes>`.
    KeyEncryptionKey,
    "KeyEncryptionKey"
);

define_secret_key_256!(
    /// 256-bit per-secret Data Encryption Key (DEK) used to encrypt a single secret payload and
    /// wrapped under a [`KeyEncryptionKey`].
    ///
    /// Zeroized on drop; `Debug` always prints `<redacted:32 bytes>`.
    DataEncryptionKey,
    "DataEncryptionKey"
);

define_secret_key_256!(
    /// 256-bit independent machine-generated recovery key combined with the user passphrase in
    /// [`derive_vault_kek`](crate::kdf::derive_vault_kek) (`1Password` 2SKD model).
    ///
    /// Zeroized on drop; `Debug` always prints `<redacted:32 bytes>`.
    RecoverySecretKey,
    "RecoverySecretKey"
);

impl RecoverySecretKey {
    /// Computes the deterministic 3-byte domain-separated SHA-256 checksum over the 256-bit key.
    #[must_use]
    pub fn checksum(&self) -> [u8; RECOVERY_KEY_CHECKSUM_LEN] {
        compute_recovery_checksum(&self.0)
    }

    /// Formats this 256-bit key with its 24-bit checksum into a checksummed `BAYT-XXXX-...`
    /// recovery string (14 groups of 4 uppercase `Base32` characters, 74 bytes total).
    ///
    /// Returns a [`Zeroizing<String>`] so the caller's formatted recovery string is scrubbed when
    /// dropped.
    #[must_use]
    pub fn to_recovery_string(&self) -> Zeroizing<String> {
        let mut payload = Zeroizing::new([0_u8; RECOVERY_PAYLOAD_LEN]);
        payload[..KEY_LEN].copy_from_slice(&self.0);
        payload[KEY_LEN..].copy_from_slice(&self.checksum());

        let encoded = Zeroizing::new(BASE32_NOPAD.encode(payload.as_slice()));
        let mut out = String::with_capacity(
            RECOVERY_KEY_PREFIX.len() + RECOVERY_BASE32_GROUPS * (1 + RECOVERY_GROUP_LEN),
        );
        out.push_str(RECOVERY_KEY_PREFIX);
        for chunk in encoded.as_bytes().as_chunks::<RECOVERY_GROUP_LEN>().0 {
            out.push('-');
            if let Ok(part) = std::str::from_utf8(chunk) {
                out.push_str(part);
            }
        }
        Zeroizing::new(out)
    }

    /// Parses and verifies a formatted `BAYT-XXXX-...` recovery string in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidRecoveryKeyFormat`] if the prefix, hyphenation, length, or
    /// uppercase `Base32` alphabet is invalid, or [`CryptoError::InvalidRecoveryKeyChecksum`] if
    /// the embedded SHA-256 checksum fails constant-time verification.
    pub fn from_recovery_string(text: &str) -> Result<Self, CryptoError> {
        let mut parts = text.split('-');
        let Some(prefix) = parts.next() else {
            return Err(CryptoError::InvalidRecoveryKeyFormat {
                reason: "empty recovery string".to_owned(),
            });
        };
        if prefix != RECOVERY_KEY_PREFIX {
            return Err(CryptoError::InvalidRecoveryKeyFormat {
                reason: format!("expected prefix `{RECOVERY_KEY_PREFIX}`"),
            });
        }

        let mut b32 = Zeroizing::new(String::with_capacity(
            RECOVERY_BASE32_GROUPS * RECOVERY_GROUP_LEN,
        ));
        let mut group_count = 0_usize;
        for group in parts {
            if group.len() != RECOVERY_GROUP_LEN {
                return Err(CryptoError::InvalidRecoveryKeyFormat {
                    reason: format!(
                        "group {} must be {RECOVERY_GROUP_LEN} characters, found {}",
                        group_count + 1,
                        group.len()
                    ),
                });
            }
            if !group.bytes().all(is_upper_base32) {
                return Err(CryptoError::InvalidRecoveryKeyFormat {
                    reason: format!(
                        "group {} contains non-canonical or non-Base32 characters",
                        group_count + 1
                    ),
                });
            }
            b32.push_str(group);
            group_count += 1;
        }
        if group_count != RECOVERY_BASE32_GROUPS {
            return Err(CryptoError::InvalidRecoveryKeyFormat {
                reason: format!(
                    "expected {RECOVERY_BASE32_GROUPS} Base32 groups, found {group_count}"
                ),
            });
        }

        let decoded_vec = BASE32_NOPAD.decode(b32.as_bytes()).map_err(|_| {
            CryptoError::InvalidRecoveryKeyFormat {
                reason: "invalid Base32 encoding or non-zero padding bits".to_owned(),
            }
        })?;
        let decoded = Zeroizing::new(decoded_vec);
        if decoded.len() != RECOVERY_PAYLOAD_LEN {
            return Err(CryptoError::InvalidRecoveryKeyFormat {
                reason: format!(
                    "expected {RECOVERY_PAYLOAD_LEN} decoded bytes, found {}",
                    decoded.len()
                ),
            });
        }

        let mut key = [0_u8; KEY_LEN];
        key.copy_from_slice(&decoded[..KEY_LEN]);
        let expected_checksum = compute_recovery_checksum(&key);
        let matches: bool = expected_checksum.ct_eq(&decoded[KEY_LEN..]).into();
        if !matches {
            key.zeroize();
            return Err(CryptoError::InvalidRecoveryKeyChecksum);
        }

        Ok(Self(key))
    }
}

fn compute_recovery_checksum(key: &[u8; KEY_LEN]) -> [u8; RECOVERY_KEY_CHECKSUM_LEN] {
    let digest = ContentDigest::of_tagged(RECOVERY_KEY_CHECKSUM_TAG, key);
    let bytes = digest.as_bytes();
    [bytes[0], bytes[1], bytes[2]]
}

const fn is_upper_base32(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'2'..=b'7')
}

/// Non-secret display hint derived from [`SecretBytes`], safe for UIs and diagnostic logs.
///
/// Only reveals the first 3 and last 4 printable non-whitespace ASCII bytes when the secret has
/// at least 16 bytes; otherwise collapses to `<secret:N bytes>`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MaskedHint(String);

impl MaskedHint {
    /// Derives a safe display hint from `secret`.
    #[must_use]
    pub fn from_secret(secret: &SecretBytes) -> Self {
        let bytes = secret.expose_secret();
        if bytes.len() >= 16
            && bytes.iter().all(|b| (0x21..=0x7E).contains(b))
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            let prefix = &text[..3];
            let suffix = &text[text.len() - 4..];
            return Self(format!("{prefix}...{suffix}"));
        }
        Self(format!("<secret:{} bytes>", bytes.len()))
    }

    /// Returns the hint string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MaskedHint {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MaskedHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for MaskedHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MaskedHint({:?})", self.0)
    }
}

impl Serialize for MaskedHint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MaskedHint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        if text.is_empty() || text.chars().any(char::is_control) {
            return Err(serde::de::Error::custom(
                "masked hint must be non-empty and contain no control characters",
            ));
        }
        Ok(Self(text.into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_types_redact_debug_and_compare_in_constant_time() {
        let a = SecretBytes::from_utf8("sk-live-secret-token-value-1234");
        let b = SecretBytes::from_utf8("sk-live-secret-token-value-1234");
        let c = SecretBytes::from_utf8("sk-live-secret-token-value-9999");

        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(format!("{a:?}"), "<redacted:31 bytes>");
        assert!(!format!("{a:?}").contains("sk-live"));

        let kek = KeyEncryptionKey::from_bytes([0x11; KEY_LEN]);
        let dek = DataEncryptionKey::from_bytes([0x22; KEY_LEN]);
        let rec = RecoverySecretKey::from_bytes([0x33; KEY_LEN]);
        assert_eq!(format!("{kek:?}"), "KeyEncryptionKey(<redacted:32 bytes>)");
        assert_eq!(format!("{dek:?}"), "DataEncryptionKey(<redacted:32 bytes>)");
        assert_eq!(format!("{rec:?}"), "RecoverySecretKey(<redacted:32 bytes>)");
    }

    #[test]
    fn recovery_key_format_and_checksum_round_trip() {
        let rec = RecoverySecretKey::from_bytes([0xA5; KEY_LEN]);
        let formatted = rec.to_recovery_string();
        assert!(formatted.starts_with("BAYT-"));
        assert_eq!(formatted.len(), 74);

        let parsed = RecoverySecretKey::from_recovery_string(&formatted).unwrap();
        assert_eq!(parsed, rec);

        // Tampering a single character inside the formatted recovery string fails checksum/format.
        let mut tampered = formatted.as_str().as_bytes().to_vec();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] = if tampered[last_idx] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered_str = std::str::from_utf8(&tampered).unwrap();
        assert!(matches!(
            RecoverySecretKey::from_recovery_string(tampered_str),
            Err(CryptoError::InvalidRecoveryKeyChecksum
                | CryptoError::InvalidRecoveryKeyFormat { .. })
        ));

        // Lowercase is non-canonical and rejected.
        assert!(matches!(
            RecoverySecretKey::from_recovery_string(&formatted.to_lowercase()),
            Err(CryptoError::InvalidRecoveryKeyFormat { .. })
        ));
    }

    #[test]
    fn masked_hint_never_leaks_short_or_binary_secrets() {
        let api_key = SecretBytes::from_utf8("sk-proj-example-secret-abcd");
        assert_eq!(api_key.masked_hint().as_str(), "sk-...abcd");

        let boundary_15 = SecretBytes::from_utf8("123456789012345");
        assert_eq!(boundary_15.masked_hint().as_str(), "<secret:15 bytes>");

        let with_space = SecretBytes::from_utf8("contains space secret 1234");
        assert_eq!(with_space.masked_hint().as_str(), "<secret:26 bytes>");

        let binary = SecretBytes::from_slice(&[0_u8, 1, 2, 255].repeat(8));
        assert_eq!(binary.masked_hint().as_str(), "<secret:32 bytes>");
    }
}
