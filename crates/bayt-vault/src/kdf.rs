//! Two-factor vault key derivation (`Argon2id` + independent 256-bit [`RecoverySecretKey`])
//! and domain-separated `HKDF-SHA256` subkey expansion (`1Password` 2SKD model, RFC 9106,
//! RFC 5869).

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::id::put_bytes;
use crate::secret::{KEY_LEN, KeyEncryptionKey, RecoverySecretKey};

/// Minimum required salt length in bytes (`128` bits).
pub const MIN_SALT_LEN: usize = 16;

/// Maximum accepted salt length in bytes.
pub const MAX_SALT_LEN: usize = 1024;

/// Domain tag mixed into `HKDF-SHA256` when combining `Argon2id` output with [`RecoverySecretKey`].
pub const KEK_COMBINE_DOMAIN: &str = "bayt-vault-kek-v1";

/// Domain prefix mixed into `HKDF-SHA256` when deriving purpose-bound subkeys via [`derive_subkey`].
pub const SUBKEY_DOMAIN_PREFIX: &str = "bayt-vault-subkey-v1";

/// Explicit `Argon2id` memory, iteration, and parallelism cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory cost in kibibytes (`KiB`).
    pub memory_kib: u32,
    /// Number of time-cost passes.
    pub iterations: u32,
    /// Number of parallel lanes.
    pub parallelism: u32,
}

impl Argon2Params {
    /// Production `Argon2id` profile (`64 MiB`, `3` iterations, `1` lane), exceeding OWASP minimum
    /// guidelines for interactive vault key derivation.
    pub const PRODUCTION: Self = Self {
        memory_kib: 65_536,
        iterations: 3,
        parallelism: 1,
    };

    /// OWASP RFC 9106 minimum `Argon2id` profile (`19 MiB`, `2` iterations, `1` lane).
    pub const OWASP_MIN: Self = Self {
        memory_kib: 19_456,
        iterations: 2,
        parallelism: 1,
    };

    /// Fast deterministic `Argon2id` profile (`32 KiB`, `1` iteration, `1` lane) reserved for
    /// unit tests, property tests, and walkthroughs.
    pub const TEST_FAST: Self = Self {
        memory_kib: 32,
        iterations: 1,
        parallelism: 1,
    };

    /// Validates that these parameters construct a legal `Argon2id` configuration.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidArgon2Params`] if `memory_kib`, `iterations`, or
    /// `parallelism` fall outside RFC 9106 bounds.
    pub fn validate(self) -> Result<(), CryptoError> {
        let _ = self.to_argon2_params()?;
        Ok(())
    }

    fn to_argon2_params(self) -> Result<Params, CryptoError> {
        Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|err| CryptoError::InvalidArgon2Params {
            reason: err.to_string(),
        })
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::PRODUCTION
    }
}

/// Derives a 256-bit [`KeyEncryptionKey`] from **both** a user passphrase (`Argon2id`) and an
/// independent 256-bit [`RecoverySecretKey`] via domain-separated `HKDF-SHA256`.
///
/// Compromising cloud-synced ciphertexts alone never reveals the passphrase without the local
/// machine's `RecoverySecretKey`, and guessing a weak passphrase against stolen encrypted data is
/// infeasible without the full 256-bit recovery key.
///
/// # Errors
///
/// Returns [`CryptoError::SaltTooShort`] if `salt.len() < 16`, [`CryptoError::SaltTooLong`] if
/// `salt.len() > 1024`, [`CryptoError::InvalidArgon2Params`] if `params` are invalid, or
/// [`CryptoError::KdfFailed`] if key derivation fails.
pub fn derive_vault_kek(
    passphrase: &[u8],
    recovery_key: &RecoverySecretKey,
    salt: &[u8],
    params: Argon2Params,
) -> Result<KeyEncryptionKey, CryptoError> {
    if salt.len() < MIN_SALT_LEN {
        return Err(CryptoError::SaltTooShort {
            min: MIN_SALT_LEN,
            found: salt.len(),
        });
    }
    if salt.len() > MAX_SALT_LEN {
        return Err(CryptoError::SaltTooLong {
            max: MAX_SALT_LEN,
            found: salt.len(),
        });
    }

    let a2_params = params.to_argon2_params()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut stretched = Zeroizing::new([0_u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, stretched.as_mut())
        .map_err(|err| CryptoError::KdfFailed {
            reason: err.to_string(),
        })?;

    let mut ikm = Zeroizing::new([0_u8; KEY_LEN * 2]);
    ikm[..KEY_LEN].copy_from_slice(stretched.as_ref());
    ikm[KEY_LEN..].copy_from_slice(recovery_key.expose_bytes());

    let mut info = Vec::with_capacity(64);
    put_bytes(&mut info, KEK_COMBINE_DOMAIN.as_bytes());
    info.extend_from_slice(&params.memory_kib.to_be_bytes());
    info.extend_from_slice(&params.iterations.to_be_bytes());
    info.extend_from_slice(&params.parallelism.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(salt), ikm.as_ref());
    let mut okm = Zeroizing::new([0_u8; KEY_LEN]);
    hk.expand(&info, okm.as_mut())
        .map_err(|err| CryptoError::KdfFailed {
            reason: err.to_string(),
        })?;
    Ok(KeyEncryptionKey::from_bytes(*okm))
}

/// Expands a purpose-bound 256-bit subkey from `kek` using `HKDF-SHA256` with canonical
/// length-prefixed framing over `(SUBKEY_DOMAIN_PREFIX, domain, context)`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidDomainTag`] if `domain` is empty, or [`CryptoError::KdfFailed`]
/// if `HKDF-Expand` fails.
pub fn derive_subkey(
    kek: &KeyEncryptionKey,
    domain: &str,
    context: &[u8],
) -> Result<KeyEncryptionKey, CryptoError> {
    if domain.is_empty() {
        return Err(CryptoError::InvalidDomainTag);
    }

    let mut info =
        Vec::with_capacity(SUBKEY_DOMAIN_PREFIX.len() + domain.len() + context.len() + 24);
    put_bytes(&mut info, SUBKEY_DOMAIN_PREFIX.as_bytes());
    put_bytes(&mut info, domain.as_bytes());
    put_bytes(&mut info, context);

    let hk = Hkdf::<Sha256>::new(None, kek.expose_bytes());
    let mut okm = Zeroizing::new([0_u8; KEY_LEN]);
    hk.expand(&info, okm.as_mut())
        .map_err(|err| CryptoError::KdfFailed {
            reason: err.to_string(),
        })?;
    Ok(KeyEncryptionKey::from_bytes(*okm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_factor_kdf_depends_on_both_passphrase_and_recovery_key() {
        let salt = [0x42_u8; MIN_SALT_LEN];
        let r1 = RecoverySecretKey::from_bytes([0x10; KEY_LEN]);
        let r2 = RecoverySecretKey::from_bytes([0x11; KEY_LEN]);

        let k_a = derive_vault_kek(
            b"correct horse battery",
            &r1,
            &salt,
            Argon2Params::TEST_FAST,
        )
        .unwrap();
        let k_a_repeat = derive_vault_kek(
            b"correct horse battery",
            &r1,
            &salt,
            Argon2Params::TEST_FAST,
        )
        .unwrap();
        let k_wrong_pass = derive_vault_kek(
            b"correct horse batterz",
            &r1,
            &salt,
            Argon2Params::TEST_FAST,
        )
        .unwrap();
        let k_wrong_rec = derive_vault_kek(
            b"correct horse battery",
            &r2,
            &salt,
            Argon2Params::TEST_FAST,
        )
        .unwrap();

        assert_eq!(k_a, k_a_repeat);
        assert_ne!(k_a, k_wrong_pass);
        assert_ne!(k_a, k_wrong_rec);
    }

    #[test]
    fn derive_vault_kek_validates_salt_and_params() {
        let rec = RecoverySecretKey::from_bytes([0xAA; KEY_LEN]);
        assert!(matches!(
            derive_vault_kek(b"pw", &rec, &[0_u8; 15], Argon2Params::TEST_FAST),
            Err(CryptoError::SaltTooShort { min: 16, found: 15 })
        ));
        assert!(matches!(
            derive_vault_kek(b"pw", &rec, &[0_u8; 1025], Argon2Params::TEST_FAST),
            Err(CryptoError::SaltTooLong {
                max: 1024,
                found: 1025
            })
        ));
        let bad_params = Argon2Params {
            memory_kib: 1,
            iterations: 1,
            parallelism: 1,
        };
        assert!(matches!(
            derive_vault_kek(b"pw", &rec, &[0_u8; 16], bad_params),
            Err(CryptoError::InvalidArgon2Params { .. })
        ));
    }

    #[test]
    fn subkey_derivation_enforces_length_prefixed_domain_separation() {
        let kek = KeyEncryptionKey::from_bytes([0x55; KEY_LEN]);
        let s1 = derive_subkey(&kek, "ab", b"cd").unwrap();
        let s2 = derive_subkey(&kek, "a", b"bcd").unwrap();
        assert_ne!(s1, s2);
        assert!(matches!(
            derive_subkey(&kek, "", b"ctx"),
            Err(CryptoError::InvalidDomainTag)
        ));
    }
}
