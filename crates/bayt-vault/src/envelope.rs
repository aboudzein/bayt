//! Zero-I/O `XChaCha20-Poly1305` envelope encryption ([`SealedSecret`]) with canonical
//! length-prefixed AAD binding `(vault_id, name, version, epoch)` across both payload ciphertext
//! and wrapped DEK, plus $O(1)$ key-epoch rotation via [`rewrap_dek`].

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::id::{ContentDigest, KeyEpoch, SecretName, VaultId, Version, put_bytes, put_u64};
use crate::secret::{DataEncryptionKey, KEY_LEN, KeyEncryptionKey, SecretBytes};

/// Extended 192-bit nonce length for `XChaCha20-Poly1305` (`24` bytes).
pub const NONCE_LEN: usize = 24;

/// Poly1305 authentication tag length (`16` bytes).
pub const TAG_LEN: usize = 16;

/// Expected byte length of `wrapped_dek` (`32`-byte DEK + `16`-byte Poly1305 tag).
pub const WRAPPED_DEK_LEN: usize = KEY_LEN + TAG_LEN;

/// Domain tag prefixed onto canonical payload AAD (`payload_aad`).
pub const PAYLOAD_AAD_TAG: &str = "bayt-vault-payload-aad-v1";

/// Domain tag prefixed onto canonical DEK-wrap AAD (`dek_aad`).
pub const DEK_AAD_TAG: &str = "bayt-vault-dek-aad-v1";

/// Domain tag prefixed onto [`SealedSecret::canonical_bytes`].
pub const SEALED_DIGEST_TAG: &str = "bayt-vault-sealed-v1";

/// Slot and key-epoch metadata cryptographically authenticated inside every [`SealedSecret`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretMeta {
    /// Owning vault identifier.
    pub vault_id: VaultId,
    /// Validated secret slot name.
    pub name: SecretName,
    /// Monotonic per-secret version (`>= 1`).
    pub version: Version,
    /// Current KEK wrapping epoch (`>= 1`).
    pub epoch: KeyEpoch,
}

/// Encrypted secret envelope holding a payload encrypted under a fresh per-secret DEK and that
/// DEK wrapped under the vault's KEK.
///
/// Both AEAD ciphertexts bind canonical length-prefixed metadata via AAD:
/// - `payload_aad(vault_id, name, version, payload_epoch)` authenticates `ciphertext`.
/// - `dek_aad(meta, payload_epoch)` authenticates `wrapped_dek`.
///
/// Storing `payload_epoch` separately from `meta.epoch` allows [`rewrap_dek`] to rotate the vault
/// KEK epoch in $O(1)$ without re-encrypting the secret payload while still preventing slot,
/// vault, version, or epoch substitution attacks.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SealedSecret {
    /// Authenticated slot metadata and current DEK wrapping epoch.
    pub meta: SecretMeta,
    /// Key epoch under which `ciphertext` was originally encrypted (`<= meta.epoch`).
    pub payload_epoch: KeyEpoch,
    /// 192-bit nonce used to wrap the DEK under the KEK.
    pub dek_nonce: [u8; NONCE_LEN],
    /// AEAD ciphertext + tag of the 32-byte DEK wrapped under the KEK (`48` bytes).
    pub wrapped_dek: Vec<u8>,
    /// 192-bit nonce used to encrypt the plaintext secret under the DEK.
    pub payload_nonce: [u8; NONCE_LEN],
    /// AEAD ciphertext + tag of the plaintext secret (`plaintext.len() + 16` bytes).
    pub ciphertext: Vec<u8>,
}

impl SealedSecret {
    /// Returns the canonical, injective, length-prefixed byte representation of this envelope.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.ciphertext.len());
        put_bytes(&mut out, SEALED_DIGEST_TAG.as_bytes());
        put_bytes(&mut out, self.meta.vault_id.as_str().as_bytes());
        put_bytes(&mut out, self.meta.name.as_str().as_bytes());
        put_u64(&mut out, self.meta.version.get());
        put_u64(&mut out, self.meta.epoch.get());
        put_u64(&mut out, self.payload_epoch.get());
        put_bytes(&mut out, &self.dek_nonce);
        put_bytes(&mut out, &self.wrapped_dek);
        put_bytes(&mut out, &self.payload_nonce);
        put_bytes(&mut out, &self.ciphertext);
        out
    }

    /// Computes the canonical SHA-256 [`ContentDigest`] committing to the entire envelope.
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        ContentDigest::sha256_raw(&self.canonical_bytes())
    }
}

/// Computes the canonical length-prefixed AAD authenticating `SealedSecret::ciphertext`.
///
/// Layout: `put(PAYLOAD_AAD_TAG) || put(vault_id) || put(name) || u64_be(version) || u64_be(payload_epoch)`.
#[must_use]
pub fn payload_aad(
    vault_id: &VaultId,
    name: &SecretName,
    version: Version,
    payload_epoch: KeyEpoch,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    put_bytes(&mut aad, PAYLOAD_AAD_TAG.as_bytes());
    put_bytes(&mut aad, vault_id.as_str().as_bytes());
    put_bytes(&mut aad, name.as_str().as_bytes());
    put_u64(&mut aad, version.get());
    put_u64(&mut aad, payload_epoch.get());
    aad
}

/// Computes the canonical length-prefixed AAD authenticating `SealedSecret::wrapped_dek`.
///
/// Layout:
/// `put(DEK_AAD_TAG) || put(vault_id) || put(name) || u64_be(version) || u64_be(meta.epoch) || u64_be(payload_epoch)`.
#[must_use]
pub fn dek_aad(meta: &SecretMeta, payload_epoch: KeyEpoch) -> Vec<u8> {
    let mut aad = Vec::with_capacity(104);
    put_bytes(&mut aad, DEK_AAD_TAG.as_bytes());
    put_bytes(&mut aad, meta.vault_id.as_str().as_bytes());
    put_bytes(&mut aad, meta.name.as_str().as_bytes());
    put_u64(&mut aad, meta.version.get());
    put_u64(&mut aad, meta.epoch.get());
    put_u64(&mut aad, payload_epoch.get());
    aad
}

/// Encrypts `plaintext` under `dek` and wraps `dek` under `kek` using `XChaCha20-Poly1305` and
/// canonical length-prefixed AAD binding `(vault_id, name, version, epoch)`.
///
/// # Errors
///
/// Returns [`CryptoError::ZeroVersion`] or [`CryptoError::ZeroEpoch`] if metadata counters are
/// zero, or [`CryptoError::AuthenticationFailed`] if AEAD encryption fails.
#[expect(
    clippy::needless_pass_by_value,
    reason = "consuming dek ensures single-use zeroization on seal"
)]
pub fn seal_secret(
    kek: &KeyEncryptionKey,
    meta: SecretMeta,
    plaintext: &SecretBytes,
    dek: DataEncryptionKey,
    dek_nonce: [u8; NONCE_LEN],
    payload_nonce: [u8; NONCE_LEN],
) -> Result<SealedSecret, CryptoError> {
    if meta.version.is_zero() {
        return Err(CryptoError::ZeroVersion);
    }
    if meta.epoch.is_zero() {
        return Err(CryptoError::ZeroEpoch);
    }

    let payload_epoch = meta.epoch;
    let p_aad = payload_aad(&meta.vault_id, &meta.name, meta.version, payload_epoch);
    let dek_cipher = XChaCha20Poly1305::new(dek.expose_bytes().into());
    let ciphertext = dek_cipher
        .encrypt(
            (&payload_nonce).into(),
            Payload {
                msg: plaintext.expose_secret(),
                aad: &p_aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let d_aad = dek_aad(&meta, payload_epoch);
    let kek_cipher = XChaCha20Poly1305::new(kek.expose_bytes().into());
    let wrapped_dek = kek_cipher
        .encrypt(
            (&dek_nonce).into(),
            Payload {
                msg: dek.expose_bytes(),
                aad: &d_aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(SealedSecret {
        meta,
        payload_epoch,
        dek_nonce,
        wrapped_dek,
        payload_nonce,
        ciphertext,
    })
}

/// Verifies `sealed.meta == *expected_meta`, unwraps the DEK under `kek`, and decrypts and
/// authenticates the secret payload into [`SecretBytes`].
///
/// # Errors
///
/// Returns [`CryptoError::ZeroVersion`], [`CryptoError::ZeroEpoch`],
/// [`CryptoError::MetadataMismatch`], [`CryptoError::InvalidCiphertextLength`], or
/// [`CryptoError::AuthenticationFailed`].
pub fn unseal_secret(
    kek: &KeyEncryptionKey,
    sealed: &SealedSecret,
    expected_meta: &SecretMeta,
) -> Result<SecretBytes, CryptoError> {
    if expected_meta.version.is_zero() {
        return Err(CryptoError::ZeroVersion);
    }
    if expected_meta.epoch.is_zero() || sealed.payload_epoch.is_zero() {
        return Err(CryptoError::ZeroEpoch);
    }
    if sealed.meta != *expected_meta || sealed.payload_epoch > expected_meta.epoch {
        return Err(CryptoError::MetadataMismatch);
    }
    if sealed.wrapped_dek.len() != WRAPPED_DEK_LEN {
        return Err(CryptoError::InvalidCiphertextLength {
            min: WRAPPED_DEK_LEN,
            found: sealed.wrapped_dek.len(),
        });
    }
    if sealed.ciphertext.len() < TAG_LEN {
        return Err(CryptoError::InvalidCiphertextLength {
            min: TAG_LEN,
            found: sealed.ciphertext.len(),
        });
    }

    let d_aad = dek_aad(expected_meta, sealed.payload_epoch);
    let kek_cipher = XChaCha20Poly1305::new(kek.expose_bytes().into());
    let raw_dek = Zeroizing::new(
        kek_cipher
            .decrypt(
                (&sealed.dek_nonce).into(),
                Payload {
                    msg: &sealed.wrapped_dek,
                    aad: &d_aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    let dek = DataEncryptionKey::try_from_slice(raw_dek.as_slice())?;

    let p_aad = payload_aad(
        &expected_meta.vault_id,
        &expected_meta.name,
        expected_meta.version,
        sealed.payload_epoch,
    );
    let dek_cipher = XChaCha20Poly1305::new(dek.expose_bytes().into());
    let plaintext = dek_cipher
        .decrypt(
            (&sealed.payload_nonce).into(),
            Payload {
                msg: &sealed.ciphertext,
                aad: &p_aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(SecretBytes::new(plaintext))
}

/// Rotates a [`SealedSecret`] from `old_kek` to `new_kek` at a strictly higher `new_epoch`
/// without re-encrypting `sealed.ciphertext`.
///
/// Unwraps the inner DEK under `old_kek`, updates `meta.epoch = new_epoch`, and re-wraps the same
/// DEK under `new_kek` with `new_dek_nonce` while keeping `payload_epoch`, `payload_nonce`, and
/// `ciphertext` intact.
///
/// # Errors
///
/// Returns [`CryptoError::ZeroVersion`], [`CryptoError::ZeroEpoch`],
/// [`CryptoError::EpochNotAdvanced`], [`CryptoError::MetadataMismatch`],
/// [`CryptoError::InvalidCiphertextLength`], or [`CryptoError::AuthenticationFailed`].
pub fn rewrap_dek(
    old_kek: &KeyEncryptionKey,
    new_kek: &KeyEncryptionKey,
    new_epoch: KeyEpoch,
    sealed: &SealedSecret,
    new_dek_nonce: [u8; NONCE_LEN],
) -> Result<SealedSecret, CryptoError> {
    if sealed.meta.version.is_zero() {
        return Err(CryptoError::ZeroVersion);
    }
    if sealed.meta.epoch.is_zero() || sealed.payload_epoch.is_zero() || new_epoch.is_zero() {
        return Err(CryptoError::ZeroEpoch);
    }
    if sealed.payload_epoch > sealed.meta.epoch {
        return Err(CryptoError::MetadataMismatch);
    }
    if new_epoch <= sealed.meta.epoch {
        return Err(CryptoError::EpochNotAdvanced {
            current: sealed.meta.epoch,
            target: new_epoch,
        });
    }
    if sealed.wrapped_dek.len() != WRAPPED_DEK_LEN {
        return Err(CryptoError::InvalidCiphertextLength {
            min: WRAPPED_DEK_LEN,
            found: sealed.wrapped_dek.len(),
        });
    }

    let old_aad = dek_aad(&sealed.meta, sealed.payload_epoch);
    let old_cipher = XChaCha20Poly1305::new(old_kek.expose_bytes().into());
    let raw_dek = Zeroizing::new(
        old_cipher
            .decrypt(
                (&sealed.dek_nonce).into(),
                Payload {
                    msg: &sealed.wrapped_dek,
                    aad: &old_aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    let dek = DataEncryptionKey::try_from_slice(raw_dek.as_slice())?;

    let new_meta = SecretMeta {
        vault_id: sealed.meta.vault_id.clone(),
        name: sealed.meta.name.clone(),
        version: sealed.meta.version,
        epoch: new_epoch,
    };
    let new_aad = dek_aad(&new_meta, sealed.payload_epoch);
    let new_cipher = XChaCha20Poly1305::new(new_kek.expose_bytes().into());
    let wrapped_dek = new_cipher
        .encrypt(
            (&new_dek_nonce).into(),
            Payload {
                msg: dek.expose_bytes(),
                aad: &new_aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(SealedSecret {
        meta: new_meta,
        payload_epoch: sealed.payload_epoch,
        dek_nonce: new_dek_nonce,
        wrapped_dek,
        payload_nonce: sealed.payload_nonce,
        ciphertext: sealed.ciphertext.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(name: &str, version: u64, epoch: u64) -> SecretMeta {
        SecretMeta {
            vault_id: VaultId::new("vault-main").unwrap(),
            name: SecretName::new(name).unwrap(),
            version: Version::new(version),
            epoch: KeyEpoch::new(epoch),
        }
    }

    #[test]
    fn seal_unseal_and_rewrap_preserve_plaintext_without_plaintext_leak() {
        let kek1 = KeyEncryptionKey::from_bytes([0x11; KEY_LEN]);
        let kek2 = KeyEncryptionKey::from_bytes([0x22; KEY_LEN]);
        let dek = DataEncryptionKey::from_bytes([0x33; KEY_LEN]);
        let meta = sample_meta("openai-api-key", 1, 1);
        let secret = SecretBytes::from_utf8("demo-payload-secret-value-001");

        let sealed =
            seal_secret(&kek1, meta.clone(), &secret, dek, [0x44; 24], [0x55; 24]).unwrap();
        let json = serde_json::to_string(&sealed).unwrap();
        assert!(!json.contains("demo-payload-secret"));

        let opened = unseal_secret(&kek1, &sealed, &meta).unwrap();
        assert_eq!(opened, secret);

        // Rotate KEK epoch 1 -> 2 without touching ciphertext.
        let rotated = rewrap_dek(&kek1, &kek2, KeyEpoch::new(2), &sealed, [0x66; 24]).unwrap();
        assert_eq!(rotated.ciphertext, sealed.ciphertext);
        assert_eq!(rotated.payload_epoch, KeyEpoch::new(1));
        assert_eq!(rotated.meta.epoch, KeyEpoch::new(2));

        assert!(matches!(
            unseal_secret(&kek1, &rotated, &rotated.meta),
            Err(CryptoError::AuthenticationFailed)
        ));
        let opened_rotated = unseal_secret(&kek2, &rotated, &rotated.meta).unwrap();
        assert_eq!(opened_rotated, secret);
    }

    #[test]
    fn slot_substitution_is_rejected_even_when_outer_metadata_is_forged() {
        let kek = KeyEncryptionKey::from_bytes([0x77; KEY_LEN]);
        let dek = DataEncryptionKey::from_bytes([0x88; KEY_LEN]);
        let meta_a = sample_meta("stripe-live-key", 1, 1);
        let meta_b = sample_meta("anthropic-api-key", 1, 1);
        let secret = SecretBytes::from_utf8("demo-slot-secret-1234");

        let sealed_a =
            seal_secret(&kek, meta_a.clone(), &secret, dek, [0x12; 24], [0x34; 24]).unwrap();

        // Untouched envelope presented for slot B fails MetadataMismatch.
        assert!(matches!(
            unseal_secret(&kek, &sealed_a, &meta_b),
            Err(CryptoError::MetadataMismatch)
        ));

        // Attacker swaps outer metadata on the ciphertext blob to claim it belongs to slot B.
        let mut forged = sealed_a.clone();
        forged.meta = meta_b.clone();
        assert!(matches!(
            unseal_secret(&kek, &forged, &meta_b),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Attacker copies only ciphertext into a freshly sealed slot B envelope.
        let mut forged_payload = seal_secret(
            &kek,
            meta_b.clone(),
            &SecretBytes::from_utf8("dummy"),
            DataEncryptionKey::from_bytes([0x99; KEY_LEN]),
            [0x56; 24],
            sealed_a.payload_nonce,
        )
        .unwrap();
        forged_payload.ciphertext = sealed_a.ciphertext;
        assert!(matches!(
            unseal_secret(&kek, &forged_payload, &meta_b),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rewrap_requires_strictly_advancing_epoch() {
        let kek1 = KeyEncryptionKey::from_bytes([0x01; KEY_LEN]);
        let kek2 = KeyEncryptionKey::from_bytes([0x02; KEY_LEN]);
        let sealed = seal_secret(
            &kek1,
            sample_meta("db-url", 1, 2),
            &SecretBytes::from_utf8("postgres://secret"),
            DataEncryptionKey::from_bytes([0x03; KEY_LEN]),
            [0x04; 24],
            [0x05; 24],
        )
        .unwrap();

        assert!(matches!(
            rewrap_dek(&kek1, &kek2, KeyEpoch::new(2), &sealed, [0x06; 24]),
            Err(CryptoError::EpochNotAdvanced { .. })
        ));
        assert!(matches!(
            rewrap_dek(&kek1, &kek2, KeyEpoch::new(1), &sealed, [0x06; 24]),
            Err(CryptoError::EpochNotAdvanced { .. })
        ));
    }
}
