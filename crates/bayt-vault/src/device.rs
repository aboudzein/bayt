//! Zero-knowledge multi-device key wrapping (`X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305`)
//! binding wrapped vault KEKs to `(vault_id, target_device_id, epoch)`.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::envelope::{NONCE_LEN, TAG_LEN};
use crate::error::{CryptoError, IdError};
use crate::id::{DeviceId, KeyEpoch, VaultId, put_bytes, put_u64};
use crate::secret::{KEY_LEN, KeyEncryptionKey};

/// `HKDF-SHA256` info domain tag used when deriving the device-wrap symmetric key from `X25519`
/// Diffie-Hellman output.
pub const DEVICE_WRAP_HKDF_TAG: &str = "bayt-vault-device-wrap-kdf-v1";

/// Canonical AAD domain tag authenticating [`DeviceKeyEnvelope::wrapped_kek`].
pub const DEVICE_WRAP_AAD_TAG: &str = "bayt-vault-device-wrap-aad-v1";

/// Expected byte length of [`DeviceKeyEnvelope::wrapped_kek`] (`32`-byte KEK + `16`-byte tag).
pub const WRAPPED_KEK_LEN: usize = KEY_LEN + TAG_LEN;

/// A device's `X25519` secret key (or an ephemeral wrapping secret key).
///
/// Automatically zeroized on drop via `x25519-dalek`; `Debug` prints only the public key, and
/// `Display`, `Serialize`, `Deserialize`, and `Clone` are intentionally omitted.
pub struct DeviceSecretKey(StaticSecret);

impl DeviceSecretKey {
    /// Constructs a device secret key from 32 caller-supplied entropy bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// Constructs a device secret key from a 32-byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyLength`] if `bytes.len() != 32`.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: KEY_LEN,
                found: bytes.len(),
            })?;
        Ok(Self::from_bytes(arr))
    }

    /// Derives the corresponding `X25519` [`DevicePublicKey`].
    #[must_use]
    pub fn public_key(&self) -> DevicePublicKey {
        let pk = PublicKey::from(&self.0);
        DevicePublicKey(*pk.as_bytes())
    }

    /// Borrows the raw 32-byte scalar bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }
}

impl ZeroizeOnDrop for DeviceSecretKey {}

impl ConstantTimeEq for DeviceSecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_bytes().ct_eq(other.0.as_bytes())
    }
}

impl PartialEq for DeviceSecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for DeviceSecretKey {}

impl fmt::Debug for DeviceSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSecretKey")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// An `X25519` public key encoded as 32 bytes (lowercase 64-character hex text in `serde` and
/// `Display`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevicePublicKey([u8; KEY_LEN]);

impl DevicePublicKey {
    /// Wraps a 32-byte `X25519` Montgomery point encoding.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a 32-byte slice as a [`DevicePublicKey`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyLength`] if `bytes.len() != 32`.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: KEY_LEN,
                found: bytes.len(),
            })?;
        Ok(Self(arr))
    }

    /// Returns the raw 32-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Formats the public key as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        HEXLOWER.encode(&self.0)
    }
}

impl FromStr for DevicePublicKey {
    type Err = IdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 64 {
            return Err(IdError::InvalidDigestLength { found: text.len() });
        }
        let mut out = [0_u8; KEY_LEN];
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

impl fmt::Display for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DevicePublicKey({self})")
    }
}

impl Serialize for DevicePublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DevicePublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

/// Encrypted vault KEK wrapped asymmetrically for one authorized device (`RFC 9180`-style
/// `X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceKeyEnvelope {
    /// Owning vault identifier.
    pub vault_id: VaultId,
    /// Target authorized device identifier.
    pub target_device_id: DeviceId,
    /// Key rotation epoch of the wrapped KEK.
    pub epoch: KeyEpoch,
    /// Sender's ephemeral `X25519` public key.
    pub ephemeral_public_key: DevicePublicKey,
    /// 192-bit AEAD nonce.
    pub nonce: [u8; NONCE_LEN],
    /// AEAD ciphertext + tag wrapping the 32-byte KEK (`48` bytes).
    pub wrapped_kek: Vec<u8>,
}

/// Canonical length-prefixed AAD authenticating [`DeviceKeyEnvelope::wrapped_kek`].
///
/// Layout: `put(DEVICE_WRAP_AAD_TAG) || put(vault_id) || put(target_device_id) || u64_be(epoch)`.
#[must_use]
pub fn device_wrap_aad(
    vault_id: &VaultId,
    target_device_id: &DeviceId,
    epoch: KeyEpoch,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    put_bytes(&mut aad, DEVICE_WRAP_AAD_TAG.as_bytes());
    put_bytes(&mut aad, vault_id.as_str().as_bytes());
    put_bytes(&mut aad, target_device_id.as_str().as_bytes());
    put_u64(&mut aad, epoch.get());
    aad
}

fn device_wrap_kdf_info(
    vault_id: &VaultId,
    target_device_id: &DeviceId,
    epoch: KeyEpoch,
    ephemeral_public_key: &DevicePublicKey,
    target_public_key: &DevicePublicKey,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(160);
    put_bytes(&mut info, DEVICE_WRAP_HKDF_TAG.as_bytes());
    put_bytes(&mut info, vault_id.as_str().as_bytes());
    put_bytes(&mut info, target_device_id.as_str().as_bytes());
    put_u64(&mut info, epoch.get());
    put_bytes(&mut info, ephemeral_public_key.as_bytes());
    put_bytes(&mut info, target_public_key.as_bytes());
    info
}

fn derive_device_wrap_key(
    shared_bytes: &[u8; KEY_LEN],
    vault_id: &VaultId,
    target_device_id: &DeviceId,
    epoch: KeyEpoch,
    ephemeral_public_key: &DevicePublicKey,
    target_public_key: &DevicePublicKey,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let info = device_wrap_kdf_info(
        vault_id,
        target_device_id,
        epoch,
        ephemeral_public_key,
        target_public_key,
    );
    let hk = Hkdf::<Sha256>::new(None, shared_bytes);
    let mut wrap_key = Zeroizing::new([0_u8; KEY_LEN]);
    hk.expand(&info, wrap_key.as_mut())
        .map_err(|err| CryptoError::KdfFailed {
            reason: err.to_string(),
        })?;
    Ok(wrap_key)
}

/// Wraps a vault [`KeyEncryptionKey`] for `target_device_id` using `X25519` Diffie-Hellman,
/// transcript-bound `HKDF-SHA256`, and `XChaCha20-Poly1305` with canonical AAD.
///
/// The caller supplies an explicit `ephemeral_secret` and `nonce` so key wrapping stays strictly
/// deterministic and zero-I/O.
///
/// # Errors
///
/// Returns [`CryptoError::ZeroEpoch`], [`CryptoError::WeakKeyExchange`] if the shared DH output is
/// non-contributory, [`CryptoError::KdfFailed`], or [`CryptoError::AuthenticationFailed`].
#[expect(
    clippy::needless_pass_by_value,
    reason = "consuming ephemeral_secret ensures single-use zeroization on wrap"
)]
pub fn wrap_kek_for_device(
    kek: &KeyEncryptionKey,
    vault_id: &VaultId,
    epoch: KeyEpoch,
    target_device_id: &DeviceId,
    target_public_key: &DevicePublicKey,
    ephemeral_secret: DeviceSecretKey,
    nonce: [u8; NONCE_LEN],
) -> Result<DeviceKeyEnvelope, CryptoError> {
    if epoch.is_zero() {
        return Err(CryptoError::ZeroEpoch);
    }

    let eph_pk = ephemeral_secret.public_key();
    let shared = ephemeral_secret
        .0
        .diffie_hellman(&PublicKey::from(*target_public_key.as_bytes()));
    if !shared.was_contributory() {
        return Err(CryptoError::WeakKeyExchange);
    }

    let wrap_key = derive_device_wrap_key(
        shared.as_bytes(),
        vault_id,
        target_device_id,
        epoch,
        &eph_pk,
        target_public_key,
    )?;
    let aad = device_wrap_aad(vault_id, target_device_id, epoch);
    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let wrapped_kek = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: kek.expose_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(DeviceKeyEnvelope {
        vault_id: vault_id.clone(),
        target_device_id: target_device_id.clone(),
        epoch,
        ephemeral_public_key: eph_pk,
        nonce,
        wrapped_kek,
    })
}

/// Unwraps a [`DeviceKeyEnvelope`] using `device_secret` after verifying that `vault_id`,
/// `target_device_id`, and `epoch` match expectations and authenticating the AEAD ciphertext.
///
/// # Errors
///
/// Returns [`CryptoError::ZeroEpoch`], [`CryptoError::VaultMismatch`],
/// [`CryptoError::DeviceMismatch`], [`CryptoError::EpochMismatch`],
/// [`CryptoError::InvalidCiphertextLength`], [`CryptoError::WeakKeyExchange`], or
/// [`CryptoError::AuthenticationFailed`].
pub fn unwrap_kek_for_device(
    device_secret: &DeviceSecretKey,
    target_device_id: &DeviceId,
    expected_vault_id: &VaultId,
    expected_epoch: KeyEpoch,
    env: &DeviceKeyEnvelope,
) -> Result<KeyEncryptionKey, CryptoError> {
    if expected_epoch.is_zero() || env.epoch.is_zero() {
        return Err(CryptoError::ZeroEpoch);
    }
    if env.vault_id != *expected_vault_id {
        return Err(CryptoError::VaultMismatch {
            expected: expected_vault_id.clone(),
            found: env.vault_id.clone(),
        });
    }
    if env.target_device_id != *target_device_id {
        return Err(CryptoError::DeviceMismatch {
            expected: target_device_id.clone(),
            found: env.target_device_id.clone(),
        });
    }
    if env.epoch != expected_epoch {
        return Err(CryptoError::EpochMismatch {
            expected: expected_epoch,
            found: env.epoch,
        });
    }
    if env.wrapped_kek.len() != WRAPPED_KEK_LEN {
        return Err(CryptoError::InvalidCiphertextLength {
            min: WRAPPED_KEK_LEN,
            found: env.wrapped_kek.len(),
        });
    }

    let target_pk = device_secret.public_key();
    let shared = device_secret
        .0
        .diffie_hellman(&PublicKey::from(*env.ephemeral_public_key.as_bytes()));
    if !shared.was_contributory() {
        return Err(CryptoError::WeakKeyExchange);
    }

    let wrap_key = derive_device_wrap_key(
        shared.as_bytes(),
        expected_vault_id,
        target_device_id,
        expected_epoch,
        &env.ephemeral_public_key,
        &target_pk,
    )?;
    let aad = device_wrap_aad(expected_vault_id, target_device_id, expected_epoch);
    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                (&env.nonce).into(),
                Payload {
                    msg: &env.wrapped_kek,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    KeyEncryptionKey::try_from_slice(plaintext.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_wrap_unwrap_and_isolation_checks() {
        let vault_id = VaultId::new("vault-main").unwrap();
        let epoch = KeyEpoch::new(1);
        let kek = KeyEncryptionKey::from_bytes([0xAB; KEY_LEN]);

        let iphone_id = DeviceId::new("iphone-16-pro").unwrap();
        let iphone_secret = DeviceSecretKey::from_bytes([0x10; KEY_LEN]);
        let iphone_pub = iphone_secret.public_key();

        let rogue_id = DeviceId::new("stolen-laptop").unwrap();
        let rogue_secret = DeviceSecretKey::from_bytes([0x20; KEY_LEN]);

        let eph_secret = DeviceSecretKey::from_bytes([0x30; KEY_LEN]);
        let env = wrap_kek_for_device(
            &kek,
            &vault_id,
            epoch,
            &iphone_id,
            &iphone_pub,
            eph_secret,
            [0x40; NONCE_LEN],
        )
        .unwrap();

        let unwrapped =
            unwrap_kek_for_device(&iphone_secret, &iphone_id, &vault_id, epoch, &env).unwrap();
        assert_eq!(unwrapped, kek);

        // Wrong device key fails AEAD authentication.
        assert!(matches!(
            unwrap_kek_for_device(&rogue_secret, &iphone_id, &vault_id, epoch, &env),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Wrong device ID, vault ID, or epoch fails before/at verification.
        assert!(matches!(
            unwrap_kek_for_device(&iphone_secret, &rogue_id, &vault_id, epoch, &env),
            Err(CryptoError::DeviceMismatch { .. })
        ));
        assert!(matches!(
            unwrap_kek_for_device(
                &iphone_secret,
                &iphone_id,
                &VaultId::new("other-vault").unwrap(),
                epoch,
                &env
            ),
            Err(CryptoError::VaultMismatch { .. })
        ));
        assert!(matches!(
            unwrap_kek_for_device(
                &iphone_secret,
                &iphone_id,
                &vault_id,
                KeyEpoch::new(2),
                &env
            ),
            Err(CryptoError::EpochMismatch { .. })
        ));

        // Low-order/all-zero public key is rejected.
        assert!(matches!(
            wrap_kek_for_device(
                &kek,
                &vault_id,
                epoch,
                &iphone_id,
                &DevicePublicKey::from_bytes([0_u8; KEY_LEN]),
                DeviceSecretKey::from_bytes([0x31; KEY_LEN]),
                [0x41; NONCE_LEN],
            ),
            Err(CryptoError::WeakKeyExchange)
        ));
    }

    #[test]
    fn device_secret_key_redacts_debug_and_public_key_hex_parses() {
        let sk = DeviceSecretKey::from_bytes([0x55; KEY_LEN]);
        let pk = sk.public_key();
        let debug_str = format!("{sk:?}");
        assert!(debug_str.contains(&pk.to_hex()));
        assert!(!debug_str.contains("55555555"));
        let parsed: DevicePublicKey = pk.to_hex().parse().unwrap();
        assert_eq!(parsed, pk);
    }
}
